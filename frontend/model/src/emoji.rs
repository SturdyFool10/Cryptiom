//! Emoji: every one of the latest Unicode emoji data (names, categories, search words, skin tones), looked up by name the way Discord
//! spells them (`:thumbsup:`) or by Unicode name (`:grinning_face:`), and text safety for the interface.
//!
//! All text in Cryptiom is UTF-8 end to end: messages, names and status lines are Unicode strings, lengths are counted in
//! characters, and nothing cuts a string at a byte offset. The one thing the drawing engine refuses is a NUL character, so
//! [`clean`] replaces it (and the other control characters that cannot be drawn) before text reaches the screen.

/// `(name, emoji)`: the short names people are used to, kept alongside the Unicode names. Names are lower case letters, digits, `_`, `+` and `-`.
/// Several names may give one emoji.
const TABLE: &[(&str, &str)] = &[
    ("thumbsup", "👍"), ("+1", "👍"), ("thumbs_up", "👍"), ("thumbsdown", "👎"), ("-1", "👎"), ("thumbs_down", "👎"),
    ("heart", "❤️"), ("red_heart", "❤️"), ("orange_heart", "🧡"), ("yellow_heart", "💛"), ("green_heart", "💚"), ("blue_heart", "💙"), ("purple_heart", "💜"),
    ("black_heart", "🖤"), ("white_heart", "🤍"), ("broken_heart", "💔"), ("sparkling_heart", "💖"), ("two_hearts", "💕"),
    ("smile", "😄"), ("smiley", "😃"), ("grinning", "😀"), ("grin", "😁"), ("laughing", "😆"), ("satisfied", "😆"), ("sweat_smile", "😅"),
    ("joy", "😂"), ("rofl", "🤣"), ("slightly_smiling_face", "🙂"), ("upside_down", "🙃"), ("wink", "😉"), ("blush", "😊"),
    ("innocent", "😇"), ("heart_eyes", "😍"), ("star_struck", "🤩"), ("kissing_heart", "😘"), ("kissing", "😗"), ("yum", "😋"),
    ("stuck_out_tongue", "😛"), ("stuck_out_tongue_winking_eye", "😜"), ("zany_face", "🤪"), ("money_mouth", "🤑"), ("hugs", "🤗"),
    ("thinking", "🤔"), ("shushing_face", "🤫"), ("zipper_mouth", "🤐"), ("neutral_face", "😐"), ("expressionless", "😑"), ("no_mouth", "😶"),
    ("smirk", "😏"), ("unamused", "😒"), ("roll_eyes", "🙄"), ("grimacing", "😬"), ("relieved", "😌"), ("pensive", "😔"), ("sleepy", "😪"),
    ("sleeping", "😴"), ("mask", "😷"), ("nerd", "🤓"), ("sunglasses", "😎"), ("cowboy", "🤠"), ("partying_face", "🥳"), ("confused", "😕"),
    ("worried", "😟"), ("slightly_frowning_face", "🙁"), ("frowning", "☹️"), ("open_mouth", "😮"), ("hushed", "😯"), ("astonished", "😲"),
    ("flushed", "😳"), ("pleading_face", "🥺"), ("fearful", "😨"), ("cold_sweat", "😰"), ("cry", "😢"), ("sob", "😭"), ("scream", "😱"),
    ("confounded", "😖"), ("persevere", "😣"), ("disappointed", "😞"), ("sweat", "😓"), ("weary", "😩"), ("tired_face", "😫"), ("yawning_face", "🥱"),
    ("triumph", "😤"), ("rage", "😡"), ("pout", "😡"), ("angry", "😠"), ("cursing_face", "🤬"), ("smiling_imp", "😈"), ("imp", "👿"),
    ("skull", "💀"), ("skull_and_crossbones", "☠️"), ("poop", "💩"), ("clown", "🤡"), ("ghost", "👻"), ("alien", "👽"), ("robot", "🤖"),
    ("wave", "👋"), ("raised_back_of_hand", "🤚"), ("raised_hand", "✋"), ("vulcan_salute", "🖖"), ("ok_hand", "👌"), ("pinching_hand", "🤏"),
    ("v", "✌️"), ("crossed_fingers", "🤞"), ("love_you_gesture", "🤟"), ("metal", "🤘"), ("call_me_hand", "🤙"), ("point_left", "👈"),
    ("point_right", "👉"), ("point_up_2", "👆"), ("point_down", "👇"), ("point_up", "☝️"), ("fist", "✊"), ("punch", "👊"), ("clap", "👏"),
    ("raised_hands", "🙌"), ("open_hands", "👐"), ("handshake", "🤝"), ("pray", "🙏"), ("writing_hand", "✍️"), ("muscle", "💪"),
    ("eyes", "👀"), ("eye", "👁️"), ("brain", "🧠"), ("tongue", "👅"), ("lips", "👄"), ("ear", "👂"), ("nose", "👃"),
    ("man", "👨"), ("woman", "👩"), ("baby", "👶"), ("person_shrugging", "🤷"), ("shrug", "🤷"), ("facepalm", "🤦"), ("bow", "🙇"),
    ("dog", "🐶"), ("cat", "🐱"), ("mouse", "🐭"), ("rabbit", "🐰"), ("fox", "🦊"), ("bear", "🐻"), ("panda", "🐼"), ("koala", "🐨"),
    ("tiger", "🐯"), ("lion", "🦁"), ("cow", "🐮"), ("pig", "🐷"), ("frog", "🐸"), ("monkey", "🐒"), ("chicken", "🐔"), ("penguin", "🐧"),
    ("bird", "🐦"), ("owl", "🦉"), ("bee", "🐝"), ("bug", "🐛"), ("butterfly", "🦋"), ("snail", "🐌"), ("turtle", "🐢"), ("snake", "🐍"),
    ("dragon", "🐉"), ("whale", "🐳"), ("dolphin", "🐬"), ("fish", "🐟"), ("octopus", "🐙"), ("crab", "🦀"), ("unicorn", "🦄"),
    ("rose", "🌹"), ("sunflower", "🌻"), ("tulip", "🌷"), ("cherry_blossom", "🌸"), ("seedling", "🌱"), ("evergreen_tree", "🌲"), ("palm_tree", "🌴"),
    ("cactus", "🌵"), ("four_leaf_clover", "🍀"), ("maple_leaf", "🍁"), ("mushroom", "🍄"),
    ("apple", "🍎"), ("green_apple", "🍏"), ("banana", "🍌"), ("grapes", "🍇"), ("watermelon", "🍉"), ("strawberry", "🍓"), ("cherries", "🍒"),
    ("peach", "🍑"), ("pineapple", "🍍"), ("avocado", "🥑"), ("tomato", "🍅"), ("eggplant", "🍆"), ("carrot", "🥕"), ("corn", "🌽"),
    ("pizza", "🍕"), ("hamburger", "🍔"), ("fries", "🍟"), ("hotdog", "🌭"), ("taco", "🌮"), ("burrito", "🌯"), ("sushi", "🍣"),
    ("ramen", "🍜"), ("spaghetti", "🍝"), ("bread", "🍞"), ("cheese", "🧀"), ("egg", "🥚"), ("bacon", "🥓"), ("cookie", "🍪"),
    ("cake", "🍰"), ("birthday", "🎂"), ("doughnut", "🍩"), ("chocolate_bar", "🍫"), ("candy", "🍬"), ("ice_cream", "🍨"), ("popcorn", "🍿"),
    ("coffee", "☕"), ("tea", "🍵"), ("beer", "🍺"), ("beers", "🍻"), ("wine_glass", "🍷"), ("cocktail", "🍸"), ("champagne", "🍾"), ("milk", "🥛"),
    ("soccer", "⚽"), ("basketball", "🏀"), ("football", "🏈"), ("baseball", "⚾"), ("tennis", "🎾"), ("8ball", "🎱"), ("trophy", "🏆"),
    ("medal", "🏅"), ("video_game", "🎮"), ("joystick", "🕹️"), ("game_die", "🎲"), ("dart", "🎯"), ("bowling", "🎳"), ("guitar", "🎸"),
    ("musical_note", "🎵"), ("notes", "🎶"), ("microphone", "🎤"), ("headphones", "🎧"), ("clapper", "🎬"), ("art", "🎨"), ("tada", "🎉"),
    ("confetti_ball", "🎊"), ("balloon", "🎈"), ("gift", "🎁"), ("ribbon", "🎀"), ("crown", "👑"), ("gem", "💎"), ("ring", "💍"),
    ("car", "🚗"), ("taxi", "🚕"), ("bus", "🚌"), ("racing_car", "🏎️"), ("bike", "🚲"), ("airplane", "✈️"), ("rocket", "🚀"), ("ship", "🚢"),
    ("train", "🚆"), ("house", "🏠"), ("office", "🏢"), ("hospital", "🏥"), ("school", "🏫"), ("earth_americas", "🌎"), ("earth_africa", "🌍"),
    ("earth_asia", "🌏"), ("globe_with_meridians", "🌐"), ("sunny", "☀️"), ("partly_sunny", "⛅"), ("cloud", "☁️"), ("rain_cloud", "🌧️"),
    ("zap", "⚡"), ("snowflake", "❄️"), ("snowman", "⛄"), ("fire", "🔥"), ("droplet", "💧"), ("ocean", "🌊"), ("rainbow", "🌈"), ("umbrella", "☔"),
    ("moon", "🌙"), ("full_moon", "🌕"), ("star", "⭐"), ("star2", "🌟"), ("sparkles", "✨"), ("comet", "☄️"), ("boom", "💥"),
    ("100", "💯"), ("anger", "💢"), ("dizzy", "💫"), ("sweat_drops", "💦"), ("dash", "💨"), ("zzz", "💤"), ("speech_balloon", "💬"),
    ("thought_balloon", "💭"), ("bell", "🔔"), ("no_bell", "🔕"), ("mega", "📣"), ("loudspeaker", "📢"), ("lock", "🔒"), ("unlock", "🔓"),
    ("key", "🔑"), ("shield", "🛡️"), ("hammer", "🔨"), ("wrench", "🔧"), ("gear", "⚙️"), ("link", "🔗"), ("paperclip", "📎"), ("scissors", "✂️"),
    ("bulb", "💡"), ("flashlight", "🔦"), ("battery", "🔋"), ("computer", "💻"), ("desktop", "🖥️"), ("keyboard", "⌨️"), ("mouse_computer", "🖱️"),
    ("phone", "📱"), ("telephone", "☎️"), ("camera", "📷"), ("tv", "📺"), ("radio", "📻"), ("floppy_disk", "💾"), ("cd", "💿"),
    ("book", "📖"), ("books", "📚"), ("notebook", "📓"), ("pencil", "✏️"), ("pen", "🖊️"), ("memo", "📝"), ("page_facing_up", "📄"),
    ("folder", "📁"), ("file_folder", "📁"), ("calendar", "📅"), ("chart_with_upwards_trend", "📈"), ("chart_with_downwards_trend", "📉"),
    ("pushpin", "📌"), ("mag", "🔍"), ("mag_right", "🔎"), ("hourglass", "⌛"), ("alarm_clock", "⏰"), ("watch", "⌚"), ("stopwatch", "⏱️"),
    ("moneybag", "💰"), ("dollar", "💵"), ("credit_card", "💳"), ("package", "📦"), ("envelope", "✉️"), ("email", "📧"), ("inbox_tray", "📥"),
    ("white_check_mark", "✅"), ("check", "✔️"), ("heavy_check_mark", "✔️"), ("ballot_box_with_check", "☑️"), ("x", "❌"), ("negative_squared_cross_mark", "❎"),
    ("no_entry", "⛔"), ("no_entry_sign", "🚫"), ("warning", "⚠️"), ("exclamation", "❗"), ("question", "❓"), ("grey_question", "❔"),
    ("grey_exclamation", "❕"), ("bangbang", "‼️"), ("interrobang", "⁉️"), ("heavy_plus_sign", "➕"), ("heavy_minus_sign", "➖"), ("infinity", "♾️"),
    ("arrow_up", "⬆️"), ("arrow_down", "⬇️"), ("arrow_left", "⬅️"), ("arrow_right", "➡️"), ("arrows_counterclockwise", "🔄"), ("repeat", "🔁"),
    ("recycle", "♻️"), ("red_circle", "🔴"), ("orange_circle", "🟠"), ("yellow_circle", "🟡"), ("green_circle", "🟢"), ("blue_circle", "🔵"),
    ("purple_circle", "🟣"), ("white_circle", "⚪"), ("black_circle", "⚫"), ("checkered_flag", "🏁"), ("triangular_flag_on_post", "🚩"),
    ("white_flag", "🏳️"), ("rainbow_flag", "🏳️‍🌈"), ("pirate_flag", "🏴‍☠️"), ("peace_symbol", "☮️"), ("yin_yang", "☯️"), ("flag_white", "🏳️"),
];

/// One emoji of the Unicode emoji data (see `tools/gen-emoji.py`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Emoji {
    /// The text to insert.
    pub glyph: &'static str,
    /// The shortcode name, from its Unicode name: `grinning_face`.
    pub name: &'static str,
    /// Its Unicode name: `grinning face`.
    pub label: &'static str,
    /// Index into [`GROUPS`].
    pub group: u8,
    /// The Unicode emoji version that added it, times ten (`150` is 15.0).
    pub since: u16,
    /// Words people search it by.
    pub keywords: &'static str,
    /// The five skin-tone forms (light to dark), or empty when it has none.
    pub tones: &'static [&'static str],
}

mod emoji_data;

/// The Unicode emoji version of the data, times ten.
pub const DATA_VERSION: u16 = 180;

/// The picker's categories, in Unicode's order.
pub const GROUPS: [&str; 9] = ["Smileys & Emotion", "People & Body", "Animals & Nature", "Food & Drink", "Travel & Places", "Activities", "Objects", "Symbols", "Flags"];

/// One emoji standing for each category, for its tab.
pub const GROUP_ICONS: [&str; 9] = ["😀", "🧑", "🐻", "🍔", "🚗", "⚽", "💡", "🔣", "🏁"];

/// The skin tones, light to dark, with a color to show for each.
pub const TONE_SWATCHES: [(&str, u32); 5] = [("Light", 0xF7DEC6), ("Medium-light", 0xE6B98E), ("Medium", 0xC48E5E), ("Medium-dark", 0x8D5A33), ("Dark", 0x4B2D1B)];

/// Every emoji, grouped and in Unicode's order, without skin-tone variants.
pub fn all() -> &'static [Emoji] {
    emoji_data::ALL
}

/// The emoji of one category.
pub fn in_group(group: usize) -> impl Iterator<Item = &'static Emoji> {
    all().iter().filter(move |e| usize::from(e.group) == group)
}

/// `e` in a skin tone (1 to 5, light to dark), or as it is when it has none or `tone` is 0.
pub fn with_tone(e: &Emoji, tone: usize) -> &'static str {
    tone.checked_sub(1).and_then(|i| e.tones.get(i)).copied().unwrap_or(e.glyph)
}

/// The emoji by shortcode: the usual short names (`thumbsup`, `joy`) and every Unicode name (`grinning_face`).
fn index() -> &'static std::collections::HashMap<&'static str, &'static str> {
    static INDEX: std::sync::OnceLock<std::collections::HashMap<&'static str, &'static str>> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let mut map = std::collections::HashMap::with_capacity(all().len() + TABLE.len());
        for e in all() {
            map.insert(e.name, e.glyph);
        }
        // The short names win where they differ from a Unicode name.
        for (n, e) in TABLE {
            map.insert(*n, *e);
        }
        map
    })
}

/// The emoji for a shortcode name (without the colons), if it is one we know.
pub fn lookup(name: &str) -> Option<&'static str> {
    index().get(name).copied()
}

/// The names that give this emoji, shortest first (for showing `:name:` back to someone).
pub fn names_of(emoji: &str) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = TABLE.iter().filter(|(_, e)| *e == emoji).map(|(n, _)| *n).chain(all().iter().filter(|e| e.glyph == emoji).map(|e| e.name)).collect();
    names.sort_by_key(|n| n.len());
    names.dedup();
    names
}

/// Names that start with `prefix`, for completing `:thu` as you type. At most `limit`, shortest first.
pub fn complete(prefix: &str, limit: usize) -> Vec<(&'static str, &'static str)> {
    let mut hits: Vec<(&'static str, &'static str)> = index().iter().filter(|(n, _)| n.starts_with(prefix)).map(|(n, e)| (*n, *e)).collect();
    hits.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then(a.0.cmp(b.0)));
    hits.truncate(limit);
    hits
}

/// Emoji matching what was typed, best first: every word typed must match its name, Unicode name, a short name or one of its
/// search words. Names that start with a word rank above names that merely contain it, and those above search words.
pub fn search(query: &str, limit: usize) -> Vec<&'static Emoji> {
    let words: Vec<String> = query.split_whitespace().map(|w| w.trim_matches(':').replace('_', " ").to_lowercase()).filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(u32, usize, &'static Emoji)> = Vec::new();
    for (order, e) in all().iter().enumerate() {
        let label = e.label.to_lowercase();
        let aliases: Vec<&str> = TABLE.iter().filter(|(_, g)| *g == e.glyph).map(|(n, _)| *n).collect();
        let mut total = 0;
        for w in &words {
            let score = if e.name.replace('_', " ") == *w || aliases.contains(&w.as_str()) {
                1000
            } else if label.starts_with(w.as_str()) {
                800
            } else if label.split(|c: char| !c.is_alphanumeric()).any(|p| p.starts_with(w.as_str())) {
                600
            } else if label.contains(w.as_str()) || aliases.iter().any(|a| a.contains(w.as_str())) {
                400
            } else if e.keywords.split(' ').any(|k| k == w) {
                300
            } else if e.keywords.split(' ').any(|k| k.starts_with(w.as_str())) {
                200
            } else {
                0
            };
            if score == 0 {
                total = 0;
                break;
            }
            total += score;
        }
        if total > 0 {
            scored.push((total, order, e));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().take(limit).map(|(_, _, e)| e).collect()
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '+' | '-')
}

/// Turns every known `:name:` in `text` into its emoji, leaving everything else (including unknown names and lone colons)
/// exactly as written. Works on characters, so any script around it is untouched.
pub fn replace_shortcodes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(':') {
        let (before, from_colon) = rest.split_at(start);
        out.push_str(before);
        // `from_colon` starts with the colon, which is one byte.
        let after = from_colon.get(1..).unwrap_or_default();
        let name_len = after.char_indices().find(|(_, c)| !is_name_char(*c)).map_or(after.len(), |(i, _)| i);
        let (name, tail) = after.split_at(name_len);
        match (!name.is_empty()).then(|| tail.strip_prefix(':')).flatten().and_then(|t| lookup(name).map(|e| (e, t))) {
            Some((emoji, remaining)) => {
                out.push_str(emoji);
                rest = remaining;
            }
            None => {
                out.push(':');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Text as the screen can take it: NUL and the other control characters (except newline and tab) become U+FFFD, so a
/// message that carries them cannot break drawing for everyone who reads it.
pub fn clean(text: &str) -> String {
    if !text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return text.to_owned();
    }
    text.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { '\u{FFFD}' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcodes_become_emoji_and_everything_else_is_left_alone() {
        assert_eq!(replace_shortcodes("nice :thumbsup: work :tada:"), "nice 👍 work 🎉");
        assert_eq!(replace_shortcodes(":+1: and :-1:"), "👍 and 👎");
        assert_eq!(replace_shortcodes("unknown :nosuchthing: stays, and so do 12:30:45, a: b, ::, and :"), "unknown :nosuchthing: stays, and so do 12:30:45, a: b, ::, and :");
        assert_eq!(replace_shortcodes(":heart::heart:"), "❤️❤️");
        assert_eq!(replace_shortcodes("日本語 :fire: العربية :smile: Привет"), "日本語 🔥 العربية 😄 Привет");
        assert_eq!(replace_shortcodes("no colons"), "no colons");
        assert_eq!(replace_shortcodes(""), "");
    }

    #[test]
    fn names_complete_and_map_back() {
        assert!(complete("thumbs", 5).iter().any(|(n, _)| *n == "thumbsup"));
        assert_eq!(names_of("👍").first(), Some(&"+1"));
        assert!(complete("grinning_f", 5).iter().any(|(n, e)| *n == "grinning_face" && *e == "😀"));
    }

    #[test]
    fn the_whole_unicode_set_is_there_in_order_with_tones_and_names() {
        assert!(all().len() > 1900, "{}", all().len());
        assert_eq!(all().first().map(|e| e.glyph), Some("😀"));
        assert!(all().iter().all(|e| usize::from(e.group) < GROUPS.len() && !e.glyph.is_empty() && !e.name.is_empty()));
        assert!(all().iter().any(|e| e.since == DATA_VERSION), "the newest emoji are included");
        assert!((0..GROUPS.len()).all(|g| in_group(g).count() > 50), "every category has plenty");
        let wave = all().iter().find(|e| e.name == "waving_hand").unwrap();
        assert_eq!(wave.tones.len(), 5);
        assert_eq!((with_tone(wave, 0), with_tone(wave, 1), with_tone(wave, 5)), ("👋", "👋🏻", "👋🏿"));
        assert_eq!(with_tone(all().iter().find(|e| e.name == "fire").unwrap(), 3), "🔥", "no tones, so no change");
        // Unicode names are shortcodes, and so are the short ones.
        assert_eq!(replace_shortcodes(":grinning_face: :thumbsup: :flag_germany: :keycap_1:"), "😀 👍 🇩🇪 1️⃣");
        // Every name is something `:name:` can say.
        assert!(all().iter().all(|e| e.name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '+' | '-'))));
        let mut names: Vec<&str> = all().iter().map(|e| e.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all().len(), "names are unique");
    }

    #[test]
    fn searching_finds_by_name_short_name_and_search_word() {
        assert_eq!(search("thumbsup", 3).first().map(|e| e.glyph), Some("👍"));
        assert_eq!(search(":fire:", 3).first().map(|e| e.glyph), Some("🔥"));
        assert!(search("grin", 20).iter().any(|e| e.glyph == "😀"));
        assert!(search("heart eyes", 10).iter().any(|e| e.glyph == "😍"));
        assert!(search("laugh", 20).iter().any(|e| e.glyph == "😂"), "by search word");
        assert!(search("germany", 5).iter().any(|e| e.glyph == "🇩🇪"));
        assert!(search("zzzzqq", 5).is_empty() && search("  ", 5).is_empty());
        assert_eq!(search("a", 7).len(), 7, "the limit holds");
    }

    #[test]
    fn cleaning_removes_only_what_the_screen_cannot_take() {
        assert_eq!(clean("a\0b\u{7}c"), "a\u{FFFD}b\u{FFFD}c");
        assert_eq!(clean("line one\nline\ttwo ñ 日本 😀"), "line one\nline\ttwo ñ 日本 😀");
    }
}
