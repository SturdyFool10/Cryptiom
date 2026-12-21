//! Constants of `frontend-client` (frontend/client), by the module they were in.

pub mod audio {
    use std::time::Duration;
    /// How long to leave a device alone after it failed to open.
    pub const RETRY_AFTER: Duration = Duration::from_secs(5);
}
pub mod call {
    use std::time::Duration;
    /// Frames quieter than this are not sent (voice activity detection), after a short hangover.
    pub const VAD_LEVEL: f32 = 0.008;
    /// How long the microphone stays open after the last loud frame, so the end of a word is not cut off (counted in frames of whatever size the format uses).
    pub const HANGOVER: Duration = Duration::from_millis(300);
    /// How often the call looks for work: sound captured, packets arrived. A packet that arrives waits at most this long to be played, and a frame this long to be sent, so
    /// it is small (the sound system's own buffers are about as big).
    pub const TICK: Duration = Duration::from_millis(5);
    /// A participant counts as speaking for this long after their last audible frame.
    pub const SPEAKING_FOR: Duration = Duration::from_millis(400);
    /// A tick of the call loop this much behind is late: the computer is not keeping up with the work.
    pub const LATE: Duration = Duration::from_millis(40);
}
pub mod roles {
    /// A role's name color can be a gradient of this many colors at the most (and of 2 at the least), which moves.
    pub const MAX_GRADIENT_COLORS: usize = 5;
}
pub mod history {
    /// How many messages of a channel's history are asked for at a time: the newest this many when it is first opened, and this many more each time the person scrolls
    /// back to the top of what is loaded.
    pub const CHUNK: usize = 30;
}
pub mod card {
    pub const MAX_NAME: usize = 32;
    pub const MAX_STATUS: usize = 128;
    pub const MAX_ABOUT: usize = 600;
    /// A clan tag: a short calling card shown beside the name.
    pub const MAX_CLAN_TAG: usize = 6;
    /// Largest avatar picture, in bytes (the server's limit).
    pub const MAX_AVATAR: usize = 192 * 1024;
}
pub mod client {
    use std::time::Duration;
    pub const TIMEOUT: Duration = Duration::from_secs(15);
    /// The most files one message can carry.
    pub const MAX_FILES_PER_MESSAGE: usize = 10;
    /// Longest a server's description and each trait may be, and most traits.
    pub const MAX_SERVER_DESCRIPTION: usize = 300;
    pub const MAX_SERVER_TRAIT: usize = 24;
    pub const MAX_SERVER_TRAITS: usize = 5;
    pub const MAX_SERVER_NAME: usize = 100;
    /// How long to wait for one address before trying the next.
    pub const PROBE: Duration = Duration::from_secs(2);
    /// The vault entry that holds the list of communities.
    pub const GUILD_LIST_ENTRY: [u8; 16] = *b"cryptiom.guilds.";
    pub const PASSWORD_SEAL_ENTRY: [u8; 16] = *b"cryptiom.pwseal.";
    // `Profile` predates vault rollback protection. Keep its wire format compatible by using a
    // namespaced value in the encrypted safety-number collection; a real account id is always hex.
    pub const VAULT_PIN_PREFIX: &str = "cryptiom:vault-pin:";
    /// How often the client re-declares its status and refreshes who is online.
    pub const BEAT: Duration = Duration::from_secs(15);
    pub mod applications {
        use std::time::Duration;
        /// How often waiting applications are looked at again.
        pub const LOOK_AGAIN: Duration = Duration::from_secs(15);
    }
    pub mod pings {
        use std::time::Duration;
        /// How many recent pings are kept for the inbox.
        pub const MAX_NOTES: usize = 200;
        /// Subscriptions are renewed this often (the server forgets one after two days).
        pub const RENEW_EVERY: Duration = Duration::from_secs(24 * 3600);
        /// A guild that is not on screen is looked at this often, one at a time, as a safety net behind the pings (it notices being removed from
        /// a guild, for one).
        pub const SWEEP_EVERY: Duration = Duration::from_secs(20);
        /// How long to wait on the realm for a ping before asking again.
        pub const WAIT_SECS: u64 = 25;
    }
    pub mod reports {
        use std::time::Duration;
        /// The permission bits that mean you handle reports: MODERATE_REPORTS and ADMINISTRATOR.
        pub const HANDLE_REPORTS: u64 = (1 << 16) | (1 << 18);
        /// How often a moderator's client looks for new reports.
        pub const CHECK_EVERY: Duration = Duration::from_secs(45);
    }
}
pub mod picture {
    /// The largest picture that is cleaned of its details before it is sent (it is held in memory while it is). A larger one is refused.
    pub const MAX_PICTURE_BYTES: usize = 128 * 1024 * 1024;
}
pub mod push {
    use std::time::Duration;
    /// The gateway's subprotocol (the server's own constant is the same one).
    pub use crate::backend::gateway::frames::SUBPROTOCOL;
    /// How often a connection says it is still there (the server drops one that has been silent for three of its own intervals, thirty seconds each).
    pub const BEAT: Duration = Duration::from_secs(10);
    /// How long a connection waits for news before it looks at what else needs doing (a stop, new subscriptions, a heartbeat).
    pub const LOOK: Duration = Duration::from_millis(250);
    /// The wait before a dropped connection is made again: the first, and the longest it grows to.
    pub const MIN_WAIT: Duration = Duration::from_secs(2);
    pub const MAX_WAIT: Duration = Duration::from_secs(30);
    /// The largest frame taken (the server sends none bigger).
    pub const FRAME_MAX: usize = 64 * 1024;
}
pub mod names {
    /// What a name-key copy is sealed with (HPKE info).
    pub const INFO: &[u8] = b"cryptiom name key v1";
    /// Most names the owner's device seals in one look at the guild (each is one event), so a guild with many channels is sealed over a few looks.
    pub const MAX_RESEAL_PER_POLL: usize = 20;
}
pub mod dm {
    pub const INFO: &[u8] = b"RFC0001 dm payload";
    /// Most devices a payload is sealed to (an account has few).
    pub const MAX_DEVICES: usize = 16;
    /// A sealed message's plaintext is never shorter than this (bytes), so short messages are all the same size.
    pub const MIN_PADDED: usize = 256;
}
pub mod filecache {
    /// How much the cache may hold before the oldest files are removed (at start-up).
    pub const CACHE_LIMIT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
}
pub mod guild {
    /// How long "never" is: far enough that no clock reaches it, small enough that time arithmetic cannot overflow.
    pub const NEVER_EXPIRES: i64 = i64::MAX / 4;
    /// Limits of a poll.
    pub const MAX_POLL_QUESTION: usize = 300;
    pub const MAX_POLL_OPTION: usize = 100;
    pub const MAX_POLL_OPTIONS: usize = 10;
    /// The content type of an unencrypted message's signed content: a text and the sender's display name.
    /// Longest unencrypted message, in characters.
    pub const MAX_PLAIN_TEXT: usize = 4000;
    pub const PLAIN_CONTENT_TYPE: &str = "application/vnd.cryptiom.message+cbor";
}
pub mod identity {
    pub const DAY_MICROS: i64 = 86_400 * 1_000_000;
    /// How long the first device's certificate lasts before it must be renewed.
    pub const DEVICE_CERT_DAYS: i64 = 90;
    /// A device renews its certificate once it has this few days left, so that one that is used is never without.
    pub const RENEW_CERT_WITHIN_DAYS: i64 = 30;
}
pub mod keyring {
    use std::time::Duration;
    /// A key is replaced at least this often, even if nothing changed.
    pub const REKEY_EVERY: Duration = Duration::from_secs(10 * 60);
    /// How many generations of another sender's key are kept, so frames already in flight still play.
    pub const KEPT: usize = 2;
    /// How long a call key that cannot be used yet (its sender is not known, in the call or in the channel's key group yet) is kept and tried again, before it is given up on.
    pub const PENDING_FOR: Duration = Duration::from_secs(30);
    /// How often the current key is sent again to everyone in the call: a key is sent once and read once, so one that was lost, or set aside for good, is made up for
    /// this way. A key a device already holds is recognised and does nothing.
    pub const RESEND_EVERY: Duration = Duration::from_secs(15);
    /// How often the key log of a participant whose computer is not known is asked for again.
    pub const LOOKUP_EVERY: Duration = Duration::from_secs(5);
}
pub mod media {
    use std::time::Duration;
    pub const SAMPLE_RATE: u32 = 48_000;
    /// 20 ms at 48 kHz.
    pub const FRAME_SAMPLES: usize = 960;
    pub const MAX_PACKET: usize = 1400;
    /// What kind of audio a frame carries: the first byte of what is encrypted (so the relay cannot see it, and anyone can decode whatever anyone sends).
    pub const TAG_OPUS: u8 = 1;
    pub const TAG_FLAC: u8 = 2;
    /// A piece of an encoded video picture (see `media::video`).
    pub const TAG_VIDEO: u8 = 3;
    /// How much of an encoded picture one datagram carries, leaving room for the tag, the piece's header, SFrame's header and tag and the relay hop's.
    pub const VIDEO_CHUNK: usize = 1000;
    /// The most pieces one picture may come in (about half a megabyte): more is refused rather than held in memory.
    pub const VIDEO_MAX_PIECES: u16 = 512;
    /// A lossless frame is a quarter of a 20 ms frame (5 ms, 240 samples a channel): small enough that even noise, which does not compress, fits one network packet
    /// (240 samples of stereo is 960 bytes), and the least delay.
    pub const FLAC_CHUNK: usize = FRAME_SAMPLES / 4;
    /// The most a lossless piece may be on the wire; bigger is refused rather than split.
    pub const MAX_FLAC_BYTES: usize = 1100;
    /// How long a relay report is believed (it comes every two seconds; a silent relay is not "all well" for long).
    pub const REPORT_VALID: Duration = Duration::from_secs(7);
    /// How long the loss on the way down is counted over before it is read.
    pub const DOWN_WINDOW: Duration = Duration::from_secs(3);
    /// Fewer datagrams than this in a window say nothing about loss.
    pub const DOWN_MIN_SAMPLES: u32 = 20;
}
pub mod pairing {
    use std::time::Duration;
    /// How long either side waits for the other before giving up (the relay keeps a session for ten minutes).
    pub const PAIRING_WAIT: Duration = Duration::from_secs(5 * 60);
    pub const POLL: Duration = Duration::from_millis(400);
    pub const DEVICE_CERT_DAYS: i64 = 90;
    pub const DAY_MICROS: i64 = 86_400 * 1_000_000;
}
pub mod peers {
    use std::time::Duration;
    /// A log fetched this recently is not fetched again (revocations still take effect within this time).
    pub const FRESH: Duration = Duration::from_secs(30);
}
pub mod profile {
    pub const MAGIC: &[u8; 8] = b"CRYPTPF1";
}
pub mod recovery {
    pub const DEVICE_CERT_DAYS: i64 = 90;
    pub const DAY_MICROS: i64 = 86_400 * 1_000_000;
}
pub mod restricted {
    /// Most devices one restricted message is wrapped for; beyond that the message cannot be sent restricted.
    pub const MAX_RECIPIENT_DEVICES: usize = 2000;
}
pub mod spatial {
    /// The most channels an output is mixed for (7.1).
    pub const MAX_CHANNELS: usize = 8;
    pub const HEAD_RADIUS: f32 = 0.0875;
    pub const SPEED_OF_SOUND: f32 = 343.0;
    /// A delay line long enough for the largest time difference at 48 kHz (about 32 samples) with room to interpolate.
    pub const DELAY: usize = 64;
}
pub mod transport {
    /// The most an ordinary answer may be.
    pub const MAX_RESPONSE: usize = 8 * 1024 * 1024;
}
