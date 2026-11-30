//! Hiding images behind a spoiler: why one is hidden, what the on-device detector may hide, and the words the person reads.
//!
//! An image is hidden for one of three reasons. The sender marked it. Or the person's own device looked at it and found something their
//! chosen level hides. Or it shows gore. The detector runs on this computer (see `cryptiom-detect`); nothing is sent anywhere.

use crate::natural_language::{dedupe, join_natural};

/// Said wherever the person chooses what is hidden: the detection is best effort, using the best models that are reasonable to run on
/// a computer, and it does not catch everything.
pub const NUDITY_CAVEAT: &str = "Nudity detection is not bulletproof and may sometimes miss things.";
pub const GORE_CAVEAT: &str = "Gore detection is not bulletproof and may sometimes miss things.";
/// Said with the settings for hiding pictures: what is never looked at, and what to do about it.
pub const VIDEO_CAVEAT: &str = "Videos are never checked. Looking at every frame of a video would take most computers over an hour and a lot of memory, so a video always plays when you click it. Animated pictures (GIFs and the like) are checked frame by frame before they show. If someone sends a video that should not be shared, report the message: reports work for videos too.";

/// What the detector can find, named the way the person reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    Genitals,
    FemaleBreasts,
    ExposedButtocks,
    SkimpyClothing,
}

impl Feature {
    pub const ALL: [Feature; 4] = [Feature::Genitals, Feature::FemaleBreasts, Feature::ExposedButtocks, Feature::SkimpyClothing];

    /// How it is named in a sentence.
    pub fn label(self) -> &'static str {
        match self {
            Self::Genitals => "genitals",
            Self::FemaleBreasts => "female breasts",
            Self::ExposedButtocks => "exposed buttocks",
            Self::SkimpyClothing => "skimpy clothing",
        }
    }

    /// Nudity: the naked features. Skimpy clothing is not nudity; a bare male chest is not a feature at all.
    pub fn is_nudity(self) -> bool {
        !matches!(self, Self::SkimpyClothing)
    }
}

/// How much the person's device hides on its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Level {
    /// Any feature hides the image.
    #[default]
    SafeForWork,
    /// Everything except nudity is allowed: only the naked features hide it.
    Sexy,
    /// The detector is off: nothing is hidden automatically.
    Nsfw,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::SafeForWork, Level::Sexy, Level::Nsfw];

    /// The name this level is saved under.
    pub fn key(self) -> &'static str {
        match self {
            Self::SafeForWork => "safe",
            Self::Sexy => "sexy",
            Self::Nsfw => "nsfw",
        }
    }

    /// The level saved under `key`; an unknown or damaged one is the default (safest) level.
    pub fn from_key(key: &str) -> Self {
        Self::ALL.into_iter().find(|l| l.key() == key).unwrap_or_default()
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SafeForWork => "Safe for work",
            Self::Sexy => "Sexy",
            Self::Nsfw => "NSFW",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::SafeForWork => "Any of these features hides the image: genitals, female breasts, exposed buttocks, skimpy clothing.",
            Self::Sexy => "Everything is allowed except nudity: genitals, female breasts and exposed buttocks hide the image.",
            Self::Nsfw => "The detector is off. Nothing is hidden automatically.",
        }
    }

    /// Whether the detector has to run at all.
    pub fn runs_detector(self) -> bool {
        self != Self::Nsfw
    }

    /// How sure, in percent, the general classifier has to be that a picture is sexually explicit before this level hides it for that alone,
    /// when the body-part detector found nothing (it is trained on photographs and can miss drawings). Looser levels ask for more. The
    /// detector being off (`Nsfw`) means nothing is hidden this way either.
    pub fn explicit_min(self) -> u8 {
        match self {
            Self::SafeForWork => 60,
            Self::Sexy => 85,
            Self::Nsfw => 101,
        }
    }

    /// Which of what was found this level hides, in a fixed order and without repeats.
    pub fn hides(self, found: &[Feature]) -> Vec<Feature> {
        let mut hidden: Vec<Feature> = found
            .iter()
            .copied()
            .filter(|f| match self {
                Self::SafeForWork => true,
                Self::Sexy => f.is_nudity(),
                Self::Nsfw => false,
            })
            .collect();
        hidden.sort();
        hidden.dedup();
        hidden
    }
}

/// How a hidden picture is blurred: a graphics setting, because the better look costs the graphics card more. There is no weaker level
/// than Low: a single cheap blur did not hide enough, so it was removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BlurQuality {
    /// The cheap, very wide blur, then a Gaussian over it to smooth away its blockiness.
    #[default]
    Low,
    /// One true Gaussian blur, 45 pixels wide. The best looking.
    High,
}

impl BlurQuality {
    pub const ALL: [BlurQuality; 2] = [BlurQuality::Low, BlurQuality::High];

    /// The name this is saved under.
    pub fn key(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::High => "high",
        }
    }

    /// The quality saved under `key`. Anything else, including the "medium" and old "low" of earlier versions, is Low: the level that is
    /// now the weakest.
    pub fn from_key(key: &str) -> Self {
        if key == "high" { Self::High } else { Self::Low }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::High => "High",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Self::Low => "A wide, cheap blur smoothed by a second one. Hides the picture well and costs your graphics card little.",
            Self::High => "A single smooth Gaussian blur 45 pixels wide. The best looking; it asks the most of your graphics card when many hidden pictures are on screen.",
        }
    }

    /// The blurs to apply, innermost first: `(kind, pixels)`.
    pub fn passes(self) -> &'static [(BlurKind, f32)] {
        match self {
            Self::Low => &[(BlurKind::Cheap, 44.0), (BlurKind::Gaussian, 16.0)],
            Self::High => &[(BlurKind::Gaussian, 45.0)],
        }
    }
}

/// Which blur a pass is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlurKind {
    /// Cheap and wide, through a chain of smaller copies of the picture.
    Cheap,
    /// A true Gaussian blur (the engine's).
    Gaussian,
}

/// What this device made of an image. Each part is `None` when it was not looked for (the settings did not ask for it at the time).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Everything found that a person can choose to hide. Which of it hides the image is up to the level when it is read, so a change of
    /// level needs no new look.
    pub features: Option<Vec<Feature>>,
    /// Whether it shows gore.
    pub gore: Option<bool>,
    /// How sure, in percent, the general classifier is that it is sexually explicit: a second opinion for what the body-part detector does not
    /// recognise (drawings, mostly).
    pub explicit: Option<u8>,
    /// Set when it could not be looked at (the detector is not available, or the picture could not be read).
    pub failed: Option<String>,
}

impl Verdict {
    /// Whether the picture still has to be looked at, for these settings: something is asked for that this verdict does not have.
    pub fn needs_look(&self, level: Level, hide_gore: bool) -> bool {
        self.failed.is_none() && ((level.runs_detector() && (self.features.is_none() || self.explicit.is_none())) || (hide_gore && self.gore.is_none()))
    }
}

/// Why an image is hidden, and so what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The sender marked it as a spoiler.
    Sender,
    /// This device found these in it.
    Detected(Vec<Feature>),
    /// The general classifier is sure enough that it is sexually explicit, though the detector named nothing.
    Explicit,
    /// It shows gore. Said without detail: even a description can upset someone.
    Gore,
    /// This device could not check it, so it is hidden until the person says to show it.
    Unchecked,
}

impl Reason {
    /// The words drawn over the image.
    pub fn message(&self) -> String {
        match self {
            Self::Sender => "The sender marked this as a spoiler".to_owned(),
            Self::Detected(features) => {
                let names: Vec<&str> = features.iter().map(|f| f.label()).collect();
                format!("This message was hidden because your device detected {}", join_natural(&dedupe(&names)))
            }
            Self::Explicit => "This message was hidden because your device detected sexually explicit content".to_owned(),
            Self::Gore => "This was marked as spoiler for featuring gore".to_owned(),
            Self::Unchecked => "Your device could not check this image".to_owned(),
        }
    }

    /// Whether a warning sign goes under the words. Only the reasons the device decided on have one; a sender's mark is just a spoiler.
    pub fn warns(&self) -> bool {
        !matches!(self, Self::Sender)
    }

    /// The reason a verdict gives for hiding at this `level` (and with gore hidden or not), if it does. Gore is said first.
    pub fn of(verdict: &Verdict, level: Level, hide_gore: bool) -> Option<Self> {
        if verdict.failed.is_some() {
            return Some(Self::Unchecked);
        }
        if hide_gore && verdict.gore == Some(true) {
            return Some(Self::Gore);
        }
        let hidden = if level.runs_detector() { level.hides(verdict.features.as_deref().unwrap_or_default()) } else { Vec::new() };
        if !hidden.is_empty() {
            return Some(Self::Detected(hidden));
        }
        // The detector named nothing to hide: the second opinion, if this level runs the detector at all.
        (level.runs_detector() && verdict.explicit.is_some_and(|sure| sure >= level.explicit_min())).then_some(Self::Explicit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_level_hides_what_it_says() {
        let all = Feature::ALL;
        assert_eq!(Level::SafeForWork.hides(&all), all.to_vec());
        assert_eq!(Level::Sexy.hides(&all), [Feature::Genitals, Feature::FemaleBreasts, Feature::ExposedButtocks]);
        assert_eq!(Level::Sexy.hides(&[Feature::SkimpyClothing]), vec![], "skimpy clothing is allowed at Sexy");
        assert_eq!(Level::Nsfw.hides(&all), vec![]);
        assert!(!Level::Nsfw.runs_detector() && Level::Sexy.runs_detector() && Level::SafeForWork.runs_detector());
        assert_eq!(Level::SafeForWork.hides(&[Feature::SkimpyClothing, Feature::Genitals, Feature::Genitals]), [Feature::Genitals, Feature::SkimpyClothing]);
    }

    #[test]
    fn blur_quality_is_low_or_high_and_every_old_name_means_low() {
        for q in BlurQuality::ALL {
            assert_eq!(BlurQuality::from_key(q.key()), q);
            assert!(!q.passes().is_empty());
        }
        assert_eq!(BlurQuality::ALL.len(), 2);
        // The names earlier versions saved: "medium" and the old, too-weak "low" both become the (stronger) Low.
        assert_eq!(BlurQuality::from_key("medium"), BlurQuality::Low);
        assert_eq!(BlurQuality::from_key("garbled"), BlurQuality::Low);
        assert_eq!(BlurQuality::default(), BlurQuality::Low);
        assert_eq!(BlurQuality::Low.passes(), [(BlurKind::Cheap, 44.0), (BlurKind::Gaussian, 16.0)]);
        assert_eq!(BlurQuality::High.passes(), [(BlurKind::Gaussian, 45.0)]);
        assert!(BlurQuality::Low.passes().len() >= 2, "no single cheap blur on its own");
    }

    #[test]
    fn the_settings_say_the_detection_can_miss_things() {
        assert!(VIDEO_CAVEAT.contains("never checked") && VIDEO_CAVEAT.contains("report"));
        for caveat in [NUDITY_CAVEAT, GORE_CAVEAT] {
            assert!(caveat.contains("not bulletproof") && caveat.contains("miss"), "{caveat}");
        }
        assert!(NUDITY_CAVEAT.starts_with("Nudity") && GORE_CAVEAT.starts_with("Gore"));
    }

    #[test]
    fn levels_are_saved_by_name_and_a_bad_name_is_the_safest_level() {
        for level in Level::ALL {
            assert_eq!(Level::from_key(level.key()), level);
        }
        assert_eq!(Level::from_key("garbled"), Level::SafeForWork);
        assert_eq!(Level::default(), Level::SafeForWork);
    }

    fn seen(features: &[Feature], gore: bool) -> Verdict {
        Verdict { features: Some(features.to_vec()), gore: Some(gore), explicit: Some(0), failed: None }
    }

    #[test]
    fn a_verdict_hides_by_the_level_it_is_read_at() {
        let both = seen(&[Feature::SkimpyClothing, Feature::Genitals], false);
        assert_eq!(Reason::of(&seen(&[], false), Level::SafeForWork, true), None);
        assert_eq!(Reason::of(&both, Level::SafeForWork, true), Some(Reason::Detected(vec![Feature::Genitals, Feature::SkimpyClothing])));
        assert_eq!(Reason::of(&both, Level::Sexy, true), Some(Reason::Detected(vec![Feature::Genitals])), "the same look, a looser level");
        assert_eq!(Reason::of(&seen(&[Feature::SkimpyClothing], false), Level::Sexy, true), None);
        assert_eq!(Reason::of(&both, Level::Nsfw, true), None);
    }

    #[test]
    fn a_sure_second_opinion_hides_what_the_detector_did_not_name_and_looser_levels_ask_for_more() {
        let drawing = |sure: u8| Verdict { features: Some(vec![]), gore: Some(false), explicit: Some(sure), failed: None };
        assert_eq!(Reason::of(&drawing(70), Level::SafeForWork, true), Some(Reason::Explicit));
        assert_eq!(Reason::of(&drawing(59), Level::SafeForWork, true), None, "not sure enough");
        assert_eq!(Reason::of(&drawing(70), Level::Sexy, true), None, "a looser level asks for more");
        assert_eq!(Reason::of(&drawing(90), Level::Sexy, true), Some(Reason::Explicit));
        assert_eq!(Reason::of(&drawing(100), Level::Nsfw, true), None, "detection off hides nothing this way either");
        // What the detector names is said instead, and a verdict made before this existed is looked at again.
        let named = Verdict { features: Some(vec![Feature::Genitals]), explicit: Some(99), ..drawing(0) };
        assert_eq!(Reason::of(&named, Level::SafeForWork, true), Some(Reason::Detected(vec![Feature::Genitals])));
        assert!(Verdict { explicit: None, ..drawing(0) }.needs_look(Level::SafeForWork, false));
        assert!(Reason::Explicit.warns() && Reason::Explicit.message().contains("sexually explicit"));
    }

    #[test]
    fn gore_has_its_own_switch_and_is_said_first() {
        let gore = seen(&[Feature::Genitals], true);
        assert_eq!(Reason::of(&gore, Level::Nsfw, true), Some(Reason::Gore), "gore is hidden even with the body-part detector off");
        assert_eq!(Reason::of(&gore, Level::SafeForWork, true), Some(Reason::Gore), "said before the other reason");
        assert_eq!(Reason::of(&gore, Level::SafeForWork, false), Some(Reason::Detected(vec![Feature::Genitals])));
        assert_eq!(Reason::of(&gore, Level::Nsfw, false), None);
    }

    #[test]
    fn a_failed_look_hides_until_the_person_says_otherwise_and_a_missing_one_asks_for_a_look() {
        let failed = Verdict { failed: Some("no model".into()), ..Verdict::default() };
        assert_eq!(Reason::of(&failed, Level::Nsfw, false), Some(Reason::Unchecked));
        assert!(!failed.needs_look(Level::SafeForWork, true), "it already failed; do not keep trying");
        // Looked at with the body-part detector off, then it is switched on: it must be looked at again for that, and only for that.
        let partial = Verdict { features: None, gore: Some(false), ..Verdict::default() };
        assert!(partial.needs_look(Level::SafeForWork, true));
        assert!(!partial.needs_look(Level::Nsfw, true));
        assert!(Verdict::default().needs_look(Level::Nsfw, true), "gore on, not looked for yet");
        assert!(!Verdict::default().needs_look(Level::Nsfw, false), "nothing asked for, nothing to look at");
    }

    #[test]
    fn the_reasons_say_the_agreed_words() {
        assert_eq!(Reason::Sender.message(), "The sender marked this as a spoiler");
        assert_eq!(Reason::Gore.message(), "This was marked as spoiler for featuring gore");
        assert_eq!(Reason::Detected(vec![Feature::Genitals]).message(), "This message was hidden because your device detected genitals");
        assert_eq!(Reason::Detected(vec![Feature::FemaleBreasts, Feature::SkimpyClothing]).message(), "This message was hidden because your device detected female breasts and skimpy clothing");
        assert_eq!(Reason::Detected(Feature::ALL.to_vec()).message(), "This message was hidden because your device detected genitals, female breasts, exposed buttocks, and skimpy clothing");
        assert!(!Reason::Sender.warns() && Reason::Gore.warns() && Reason::Detected(vec![]).warns());
        assert!(!Reason::Gore.message().to_lowercase().contains("blood"), "gore is not described");
    }
}
