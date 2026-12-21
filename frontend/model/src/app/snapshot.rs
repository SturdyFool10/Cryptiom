//! What the worker tells the window, and the whole picture it draws from.

use super::*;

/// One account kept on this computer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountEntry {
    pub id: String,
    /// Its username, or a placeholder for one that is still being set up.
    pub label: String,
    /// Whether `label` is the account's real username (it is learned the first time the account is unlocked).
    pub named: bool,
    /// Unlocked in this window right now (so it keeps receiving messages while another account is shown).
    pub signed_in: bool,
    /// Something arrived for it while another account was shown.
    pub news: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The accounts on this computer and which one is open (or about to be).
    Accounts { list: Vec<AccountEntry>, current: String },
    /// Another already-unlocked account is about to be shown: forget what the window held, a `Ready` follows.
    Reset,
    /// First thing the controller says: is there a profile to unlock, or must one be created?
    Start { profile_exists: bool },
    /// A long operation (key derivation, network) is running.
    Busy(String),
    /// The server asks these questions before it considers a new account: show them on the sign-up screen.
    ApplicationQuestions(Vec<String>),
    /// Something failed, in words for the person.
    Error(String),
    /// Shown once after creating an account; the person must write these down.
    RecoveryCodes(Vec<String>),
    /// This account was the first on its identity server, so it owns it.
    OwnerWelcome,
    /// Whether a duress password is set on this computer.
    DuressSet(bool),
    /// The duress password was typed: every account on this computer is gone and the app is a fresh install. Forget everything.
    Wiped,
    /// Signed in. Replaces the snapshot.
    Ready(Snapshot),
    /// Something changed (new messages, a new channel, a joined guild).
    Snapshot(Snapshot),
    /// A conversation was opened (by username lookup); the UI should show it.
    OpenDm { peer: String },
    /// A fetched file's decrypted bytes.
    FileReady { file_id: String, bytes: Vec<u8> },
    /// The call this device is in (or none). Sent often while in a call so speaking indicators stay live.
    Call(Option<CallSnap>),
    /// New pictures of the people in the call who have a camera on, and everyone who has one on screen now (a picture of anyone else is to be let go of). Memory only.
    CallPictures { fresh: Vec<CallPicture>, present: Vec<String> },
    /// The camera test is on or over (it ends by itself when the camera cannot be had; a notice says why).
    CameraTest { on: bool },
    /// The answer to `Command::ProbeVideo`.
    VideoAbilities(VideoAbilities),
    /// What this device made of a picture it fetched (see `censor::Verdict`). Sent before the picture's bytes are shown.
    FileScan { file_id: String, verdict: crate::censor::Verdict },
    /// A short message for the person that is not an error.
    Notice(String),
    /// What the web page at `url` says about itself, or `None` when it could not be read (see `Command::Preview`).
    Preview { url: String, page: Option<PreviewSnap> },
    /// The answer to `Command::WebImage`: the id the picture is known by (a `FileReady` with that id came first), or `None` if it could not be had.
    WebImage { url: String, id: Option<String> },
    /// The answer to `Command::WebVideo`: the id the video is known by (a `FileReady` with that id came first), or `None` if it could not be had.
    WebVideo { url: String, id: Option<String> },
    /// The answer to `Command::WebAudio`: the id the song is known by (`webm.` for a preview, whose bytes came first in a `FileReady`; `webs.` for a song read as it plays), the
    /// other songs of its album or playlist as (address, title) when it is one (empty otherwise), or no id if it could not be had.
    WebAudio { url: String, id: Option<String>, queue: Vec<(String, String)> },
    /// The invite needs an application: the server's name and what it asks.
    Apply { link: String, guild_name: String, description: String, traits: Vec<String>, questions: Vec<String> },
    /// Who is typing in the followed channel (names, not counting you). Sent when it changes.
    Typing { guild: String, channel: String, names: Vec<String> },
    /// Progress of adding another computer to this account.
    Pairing(PairingUpdate),
    /// Progress of a passkey ceremony, to show while the person touches a key or scans a code.
    Passkey(PasskeyUpdate),
    /// The safety number shared with a person, and where it stands.
    Safety { peer: String, number: String, state: SafetyState },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// What this account may do on its identity server, and who else is on the team. None for an ordinary account.
    pub team: Option<TeamSnap>,
    /// Hex account ids you ignore and block.
    pub ignored: Vec<String>,
    pub blocked: Vec<String>,
    /// The same people with the names to show for them.
    pub ignored_people: Vec<PersonSnap>,
    pub blocked_people: Vec<PersonSnap>,
    /// Reports addressed to you (as someone who handles reports), newest first.
    pub reports: Vec<ReportSnap>,
    /// Reports you have sent, newest first.
    pub sent_reports: Vec<SentReportSnap>,
    /// What you show others.
    pub my_card: CardSnap,
    pub handle: String,
    pub status: Status,
    /// The servers, each shared (`Arc`): the window keeps hold of the one it is drawing without copying its members, channels and messages.
    pub guilds: Vec<std::sync::Arc<GuildSnap>>,
    /// Recent pings, newest first (the inbox).
    pub inbox: Vec<PingSnap>,
    pub dms: Vec<DmSnap>,
    /// The computers this account is signed in on.
    pub devices: Vec<DeviceSnap>,
}

/// Someone, by account id and the name to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonSnap {
    pub account: String,
    pub name: String,
}

/// What a web page says about itself, for the preview under a message that links to it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviewSnap {
    pub title: String,
    pub description: String,
    pub site: String,
    /// The id the page's picture is known by (`preview.<hash>`), when one was fetched. It is handled like any picture sent in a message:
    /// looked at on this computer, and hidden by the same settings.
    pub image: Option<String>,
    /// The page's own color (`theme-color`), `0xRRGGBB`: the bar down the card's side, as in Discord.
    pub color: Option<u32>,
    /// The page asked for a large picture (`twitter:card` is `summary_large_image`); otherwise the picture is a small one beside the text.
    pub large_image: bool,
    /// What the page says its picture shows (`og:image:alt`).
    pub image_alt: String,
    /// What the page's oEmbed says it is: `video`, `photo`, `rich` or `link`; empty when it has none.
    pub kind: String,
    /// Who made it (oEmbed's `author_name`): the channel of a video.
    pub author: String,
    /// How long a video runs, in seconds (`og:video:duration`, or the page's `duration`); 0 when not said.
    pub duration_secs: u32,
    /// The video file itself, when the page names one this app can play (`og:video` of a video type), as a full address.
    pub video_url: Option<String>,
}

impl Snapshot {
    pub fn dm(&self, peer: &str) -> Option<&DmSnap> {
        self.dms.iter().find(|d| d.peer == peer)
    }

    pub fn guild(&self, id: &str) -> Option<&GuildSnap> {
        self.guilds.iter().find(|g| g.id == id).map(|g| &**g)
    }

    /// A shared hold of the server, for code that needs it while it borrows the rest of the window mutably: taking it copies nothing.
    pub fn guild_arc(&self, id: &str) -> Option<std::sync::Arc<GuildSnap>> {
        self.guilds.iter().find(|g| g.id == id).cloned()
    }

    /// What the one-stop search knows: guilds, their channels, and people seen in messages.
    pub fn directory(&self) -> Directory {
        let mut people: Vec<PersonEntry> = Vec::new();
        // Who is already listed, so that a person is looked for once and not by going through the list for each message.
        let mut listed: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut servers = Vec::new();
        let mut channels = Vec::new();
        for g in &self.guilds {
            let mut members: Vec<String> = Vec::new();
            let mut in_server: std::collections::HashSet<&str> = std::collections::HashSet::new();
            for c in &g.channels {
                channels.push(ChannelEntry { id: c.id.clone(), server_id: g.id.clone(), name: c.name.clone() });
                for m in &c.messages {
                    if in_server.insert(&m.sender) {
                        members.push(m.sender.to_string());
                    }
                    if listed.insert(m.sender.to_string()) {
                        people.push(PersonEntry { id: m.sender.to_string(), name: if m.name.is_empty() { short(&m.sender) } else { m.name.to_string() } });
                    }
                }
            }
            servers.push(ServerEntry { id: g.id.clone(), name: g.name.clone(), members });
        }
        let conversations = self.dms.iter().filter(|d| d.accepted).map(|d| ConversationEntry { id: d.peer.clone(), title: if d.name.is_empty() { short(&d.peer) } else { d.name.clone() }, with: vec![d.peer.clone()] }).collect();
        for d in &self.dms {
            if listed.insert(d.peer.clone()) {
                people.push(PersonEntry { id: d.peer.clone(), name: if d.name.is_empty() { short(&d.peer) } else { d.name.clone() } });
            }
        }
        Directory { servers, channels, people, conversations }
    }
}

/// Lower-cases one character at a time, so positions in the result are positions in the original.
pub(super) fn fold(text: &str) -> Vec<char> {
    text.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
}

/// A line of `text` around where `words` first appear, with `...` where it was cut.
pub(super) fn snippet(text: &str, words: &[Vec<char>]) -> String {
    let chars: Vec<char> = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let lower = fold(text);
    let at = words.iter().filter_map(|w| lower.windows(w.len().max(1)).position(|win| win == w.as_slice()).map(|p| (p, w.len()))).min();
    let (start, end) = match at {
        Some((p, n)) => (p.saturating_sub(30), (p + n + 70).min(chars.len())),
        None => (0, chars.len().min(100)),
    };
    format!("{}{}{}", if start > 0 { "…" } else { "" }, chars.get(start..end).unwrap_or_default().iter().collect::<String>().trim(), if end < chars.len() { "…" } else { "" })
}

/// The messages this window already holds, searched as they are: nothing is sent anywhere to look for them.
impl MessageIndex for Snapshot {
    fn search(&self, text: &str, limit: usize) -> Vec<MessageHit> {
        let words: Vec<Vec<char>> = text.split_whitespace().map(fold).collect();
        if words.is_empty() {
            return Vec::new();
        }
        let matches = |m: &MessageSnap| {
            if m.deleted || !m.readable || m.text.is_empty() {
                return false;
            }
            let hay = fold(&m.text);
            words.iter().all(|w| hay.windows(w.len().max(1)).any(|win| win == w.as_slice()))
        };
        let author = |m: &MessageSnap| if m.mine { "You".to_owned() } else { m.name.to_string() };
        let mut found: Vec<MessageHit> = Vec::new();
        for g in &self.guilds {
            for ch in g.channels.iter().filter(|c| !c.voice) {
                for m in ch.messages.iter().filter(|m| !m.id.is_empty() && matches(m)) {
                    found.push(MessageHit { id: m.id.clone(), channel_id: ch.id.clone(), server_id: Some(g.id.clone()), author_id: m.sender.to_string(), snippet: snippet(&crate::spoiler::hide(&m.text), &words), author: author(m), location: format!("#{} in {}", ch.name, g.name), at_micros: m.at_micros });
                }
            }
        }
        for d in &self.dms {
            let with = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
            for m in d.messages.iter().filter(|m| !m.id.is_empty() && matches(m)) {
                found.push(MessageHit { id: m.id.clone(), channel_id: d.peer.clone(), server_id: None, author_id: m.sender.to_string(), snippet: snippet(&crate::spoiler::hide(&m.text), &words), author: author(m), location: format!("a direct message with {with}"), at_micros: m.at_micros });
            }
        }
        found.sort_by_key(|h| std::cmp::Reverse(h.at_micros));
        found.truncate(limit);
        found
    }
}

/// How many messages from other people arrived after the first `seen` messages.
pub fn unread(messages: &[MessageSnap], seen: usize) -> usize {
    messages.iter().skip(seen).filter(|m| !m.mine && !m.deleted).count()
}

/// A short stand-in for a person with no name: the first characters of their id.
pub fn short(id: &str) -> String {
    id.chars().take(8).collect()
}
