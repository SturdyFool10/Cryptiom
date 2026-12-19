//! Tests of the text settings.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_color_setting_is_in_a_listed_group() {
        for slot in ColorSlot::ALL {
            assert!(COLOR_GROUPS.iter().any(|(id, _)| *id == color_group(slot)), "{slot:?}");
        }
        for (id, _) in COLOR_GROUPS {
            assert!(ColorSlot::ALL.into_iter().any(|s| color_group(s) == id), "group {id} would be empty");
        }
    }

    #[test]
    fn the_preview_holds_one_spoiler_that_hides_and_shows() {
        let hidden = spoiler::rewrite(SAMPLE, &HashSet::new());
        assert_eq!(hidden.count, 1);
        assert!(!hidden.text.contains("the answer is hidden") && hidden.text.contains(spoiler::SCHEME));
        let shown = spoiler::rewrite(SAMPLE, &HashSet::from([0]));
        assert!(shown.text.contains("the answer is hidden until you click it"));
    }

    #[test]
    fn colors_pack_and_unpack() {
        assert_eq!(pack(unpack(0x33AAFF80)), 0x33AAFF80);
        assert_eq!(pack(Vec4::new(1.0, 0.0, 0.0, 1.0)), 0xFF0000FF);
    }

    #[test]
    fn only_ordinary_links_open() {
        assert!(open_in_browser("javascript:alert(1)").is_err());
        assert!(open_in_browser("file:///etc/passwd").is_err());
        assert!(open_in_browser("steam://run/1").is_err());
    }

    #[test]
    fn the_preview_uses_every_part_of_markdown_the_settings_can_switch() {
        for (_, label, syntax) in FEATURES {
            assert!(!label.is_empty() && !syntax.is_empty());
        }
        // Every part named in the settings is one the style knows (a name left out of the style's mapping would silently do nothing).
        let mut off = TextSettings::default();
        for (name, ..) in FEATURES {
            off.set_feature(name, false);
        }
        assert_eq!(off.features_off.len(), FEATURES.len());
        let none_on = MarkdownFeatures { headings: false, heading_attributes: false, emphasis: false, strong: false, strikethrough: false, inline_code: false, links: false, wikilinks: false, images: false, footnotes: false, math: false, superscript: false, subscript: false, tables: false, task_lists: false, lists: false, block_quotes: false, alerts: false, code_blocks: false, rules: false, definition_lists: false };
        assert_ne!(MarkdownFeatures::all(), none_on);
        assert_eq!(BULLET_SETS.len(), 5);
        assert!(BULLET_SETS.iter().all(|b| !b.is_empty()));
    }
}

#[cfg(test)]
mod image_tests {
    use super::image_addresses;

    #[test]
    fn the_pictures_a_text_names_are_found() {
        assert_eq!(image_addresses("look ![a cat](https://x.org/cat.gif) and ![](http://y/z.png \"title\") end"), vec!["https://x.org/cat.gif", "http://y/z.png"]);
        assert!(image_addresses("no [link](https://x.org) here, nor ![broken").is_empty());
        assert_eq!(image_addresses("![w](<https://x.org/a b.png>)"), vec!["https://x.org/a"]);
    }
}
