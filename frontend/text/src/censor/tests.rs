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
